"""面板版本检查及独立于主服务的 Linux/systemd 更新任务。"""

from __future__ import annotations

import ast
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
import time
from typing import Any
import urllib.error
import urllib.request

if __package__:
    from . import config
else:  # systemd-run 直接运行本文件，无需安装 Python 包。
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from exitweave import config

REPOSITORY = config.UPDATE_REPOSITORY
BRANCH = config.UPDATE_BRANCH
API_URL = config.UPDATE_GITHUB_API
SHA = re.compile(r"[0-9a-f]{40}")
RUNNING = {"queued", "fetching", "installing", "restarting"}


class UpdateError(RuntimeError):
    pass


class UpdateManager:
    def __init__(self, repo_dir: Path | None = None) -> None:
        self.repo_dir = Path(repo_dir or config.WORK_ROOT).resolve()
        self.status_file = self.repo_dir / "data" / "update-status.json"
        self._lock = threading.RLock()
        self._latest: str | None = None
        self._checked_at = 0.0
        self._cached: dict[str, Any] | None = None
        try:
            self.current_commit = self._git("rev-parse", "HEAD")
        except UpdateError:
            self.current_commit = ""

    def _run(self, command: list[str], timeout: int = 20) -> str:
        env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_MERGE_AUTOEDIT="no")
        try:
            result = subprocess.run(command, cwd=self.repo_dir, env=env, check=True,
                                    capture_output=True, text=True, encoding="utf-8",
                                    errors="replace", timeout=timeout)
            return result.stdout.strip()
        except subprocess.TimeoutExpired as exc:
            raise UpdateError("操作超时，请检查 VPS 到 GitHub 的网络连接") from exc
        except (OSError, subprocess.CalledProcessError) as exc:
            # 不转发子进程输出，防止自定义 Git 配置中的凭据进入面板。
            raise UpdateError(f"{command[0]} 执行失败，请检查 VPS 服务日志及仓库状态") from exc

    def _git(self, *args: str, timeout: int = 20) -> str:
        return self._run(["git", "-C", str(self.repo_dir), *args], timeout)

    def _validate_repository(self) -> None:
        if Path(self._git("rev-parse", "--show-toplevel")).resolve() != self.repo_dir:
            raise UpdateError("项目目录不是独立的 Git 仓库")
        if self._git("remote", "get-url", "origin") not in {
            REPOSITORY, "git@github.com:fengyuemoo/ExitWeave.git",
        }:
            raise UpdateError("仓库 origin 与 ExitWeave 配置不一致")
        if self._git("branch", "--show-current") != BRANCH:
            raise UpdateError("仅支持更新 main 分支，请先处理当前分支")
        if self._git("status", "--porcelain", "--untracked-files=normal"):
            raise UpdateError("项目目录有未提交修改或未忽略文件，已停止以保护现有文件")

    def _system_ready(self) -> None:
        if sys.platform != "linux" or not hasattr(os, "geteuid") or os.geteuid() != 0:
            raise UpdateError("在线更新需要 Linux VPS 上的 root/systemd 安装")
        self._run(["systemctl", "is-active", "--quiet", "exitweave.service"])
        directory = self._run(["systemctl", "show", "--property=WorkingDirectory",
                               "--value", "exitweave.service"])
        if Path(directory).resolve() != self.repo_dir:
            raise UpdateError("运行中的 exitweave.service 使用了其他项目目录")

    def _remote_commit(self) -> dict[str, str]:
        request = urllib.request.Request(API_URL, headers={
            "Accept": "application/vnd.github+json", "User-Agent": "ExitWeave-update-check",
        })
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                raw = response.read(262145)
            if len(raw) > 262144:
                raise UpdateError("GitHub 更新信息过大")
            data = json.loads(raw)
            sha = data["sha"]
            if not isinstance(sha, str) or SHA.fullmatch(sha) is None:
                raise ValueError("invalid commit")
            details = data["commit"]
            message = str(details.get("message") or "无提交说明").strip().splitlines()
            return {"commit": sha, "message": message[0][:500] if message else "无提交说明",
                    "date": str((details.get("committer") or {}).get("date") or "")}
        except urllib.error.HTTPError as exc:
            if exc.code in (403, 429):
                raise UpdateError("GitHub 接口限流，请稍后重试") from exc
            raise UpdateError(f"GitHub 更新检查失败（HTTP {exc.code}）") from exc
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            raise UpdateError("无法读取 GitHub 更新信息，请检查 VPS 网络后重试") from exc

    def check(self) -> dict[str, Any]:
        # 串行检查，短期缓存避免重复点击消耗 GitHub 匿名配额。
        with self._lock:
            if self._cached and time.time() - self._checked_at < 60:
                return {**self._cached, "task_status": self.status()}
            result: dict[str, Any] = {
                "ok": False, "current_version": config.VERSION,
                "current_commit": self.current_commit,
                "current_commit_short": self.current_commit[:7] or "未知",
                "latest_commit_short": "未知", "update_available": False,
                "can_update": False, "checked_at": int(time.time()),
                "task_status": self.status(),
            }
            self._latest = None
            try:
                if not self.current_commit:
                    raise UpdateError("当前目录没有 Git 版本记录，请使用 VPS 安装脚本部署")
                remote = self._remote_commit()
                self._latest = remote["commit"]
                result.update(ok=True, latest_commit=remote["commit"],
                              latest_commit_short=remote["commit"][:7],
                              latest_message=remote["message"], latest_date=remote["date"],
                              update_available=self.current_commit != remote["commit"])
                try:
                    self._validate_repository()
                    self._system_ready()
                    if self._git("rev-parse", "HEAD") != self.current_commit:
                        raise UpdateError("磁盘代码已更新，请等待服务重启后再检查")
                    result["can_update"] = True
                except UpdateError as exc:
                    result["blocked_reason"] = str(exc)
            except UpdateError as exc:
                result["error"] = str(exc)
            self._checked_at = time.time()
            self._cached = result
            return dict(result)

    def status(self) -> dict[str, Any]:
        try:
            data = json.loads(self.status_file.read_text(encoding="utf-8"))
            if (not isinstance(data, dict)
                    or data.get("state") not in RUNNING | {"succeeded", "failed"}
                    or not isinstance(data.get("message"), str)
                    or not isinstance(data.get("updated_at"), (int, float))
                    or not math.isfinite(data["updated_at"])):
                raise ValueError("invalid update status")
        except FileNotFoundError:
            return {"state": "idle", "message": "尚无更新任务", "running": False}
        except (OSError, ValueError):
            return {"state": "failed", "message": "更新状态文件无法读取，请重新检查更新",
                    "running": False}
        data["running"] = data.get("state") in RUNNING
        # worker 每一步都有超时，处理机器重启或任务被外部终止留下的状态。
        if data["running"] and time.time() - data.get("updated_at", 0) > 600:
            data.update(state="failed", running=False, message="更新任务已中断或超时，请重新检查更新")
        return data

    def snapshot(self) -> dict[str, Any]:
        result = dict(self._cached or {})
        result.update(current_version=config.VERSION, current_commit=self.current_commit,
                      current_commit_short=self.current_commit[:7] or "未知",
                      task_status=self.status())
        return result

    def _save_status(self, state: str, message: str, target: str) -> None:
        self.status_file.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.status_file.with_suffix(".tmp")
        temporary.write_text(json.dumps({"state": state, "message": message,
                                         "target_commit": target, "updated_at": time.time()},
                                        ensure_ascii=False), encoding="utf-8")
        temporary.replace(self.status_file)

    def apply(self, expected_commit: str = "") -> dict[str, Any]:
        with self._lock:
            if self.status()["running"]:
                raise UpdateError("更新任务已经在进行中")
            if not self._latest or time.time() - self._checked_at > 600:
                raise UpdateError("请先检查更新，再点击立即更新")
            target = self._latest
            if expected_commit != target or SHA.fullmatch(expected_commit) is None:
                raise UpdateError("版本信息已变化，请重新检查更新后再确认")
            if target == self.current_commit:
                raise UpdateError("当前已经是最新提交")
            self._validate_repository()
            self._system_ready()
            if self._git("rev-parse", "HEAD") != self.current_commit:
                raise UpdateError("磁盘代码与运行版本不一致，请重启服务后重新检查")
            self._save_status("queued", "更新任务已排队", target)
            try:
                # transient unit 位于独立 cgroup，主服务重启不会终止更新任务。
                self._run(["systemd-run", "--unit=exitweave-update", "--collect",
                           "--property=Type=exec", "--property=UMask=0077",
                           "--property=RuntimeMaxSec=540", "--working-directory=" + str(self.repo_dir),
                           sys.executable, "-B", str(Path(__file__).resolve()), "--worker", target,
                           self.current_commit])
            except UpdateError as exc:
                self._save_status("failed", str(exc), target)
                raise
            self._cached = None
            return {"ok": True, "status": "started", "target_commit": target,
                    "message": "更新任务已启动，完成后服务会自动重启"}

    def _validate_candidate(self, target: str) -> None:
        """读取目标提交检查语法及服务模板，不提前执行目标版本。"""
        names = self._git("ls-tree", "-r", "--name-only", target, "--", "exitweave")
        if "exitweave/main.py" not in names.splitlines():
            raise UpdateError("目标版本缺少启动文件，已停止更新")
        for name in names.splitlines():
            if name.endswith(".py"):
                try:
                    ast.parse(self._git("show", f"{target}:{name}"), filename=name)
                except (SyntaxError, ValueError) as exc:
                    raise UpdateError(f"目标版本的 {name} 语法检查失败，已停止更新") from exc
        old_unit = self._git("show", "HEAD:deploy/exitweave.service")
        new_unit = self._git("show", f"{target}:deploy/exitweave.service")
        if old_unit != new_unit:
            raise UpdateError("目标版本更改了 systemd 服务配置，请在 VPS 使用安装命令更新")

    def run_worker(self, target: str, previous: str) -> int:
        """仅由 VPS 独立 transient unit 调用，浏览器无法指定命令。"""
        try:
            if SHA.fullmatch(target) is None or SHA.fullmatch(previous) is None:
                raise UpdateError("提交编号格式无效")
            self._validate_repository()
            if self._git("rev-parse", "HEAD") != previous:
                raise UpdateError("更新期间本地提交发生变化，已停止更新")
            self._save_status("fetching", "正在从 GitHub 获取已检查的版本", target)
            # 固定 HTTPS 仓库，避免本地 origin 重定向到其他远程。
            self._git("fetch", "--no-tags", REPOSITORY, BRANCH, timeout=120)
            if self._git("rev-parse", "FETCH_HEAD") != target:
                raise UpdateError("远程版本在检查后发生变化，请重新检查再更新")
            try:
                self._git("merge-base", "--is-ancestor", previous, target)
            except UpdateError as exc:
                raise UpdateError("远程历史无法从当前版本快进，已停止更新") from exc
            self._validate_candidate(target)
            self._validate_repository()
            if self._git("rev-parse", "HEAD") != previous:
                raise UpdateError("校验期间本地提交发生变化，已停止更新")
            self._save_status("installing", "正在快进更新项目代码", target)
            self._git("-c", "core.hooksPath=/dev/null", "merge", "--ff-only", target, timeout=60)
            self._save_status("restarting", "代码已更新，正在重启 ExitWeave", target)
            self._run(["systemctl", "restart", "exitweave.service"], timeout=60)
            time.sleep(3)
            self._run(["systemctl", "is-active", "--quiet", "exitweave.service"])
            self._save_status("succeeded", "更新完成，ExitWeave 服务已重启", target)
            return 0
        except Exception as exc:
            message = str(exc) if isinstance(exc, UpdateError) else "更新任务异常，请查看 VPS 更新服务日志"
            print(message, file=sys.stderr, flush=True)
            self._save_status("failed", message, target)
            return 1


if __name__ == "__main__":
    if len(sys.argv) != 4 or sys.argv[1] != "--worker":
        raise SystemExit("请通过 ExitWeave 面板启动更新")
    raise SystemExit(UpdateManager().run_worker(sys.argv[2], sys.argv[3]))
