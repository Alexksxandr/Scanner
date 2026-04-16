from __future__ import annotations

from dataclasses import dataclass
import subprocess
from typing import Protocol


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str
    stderr: str


class CommandExecutor(Protocol):
    def run(self, args: list[str], cwd: str | None = None, timeout: int | None = None) -> CommandResult:
        """Run a command in the target environment."""


class LocalCommandExecutor:
    def run(self, args: list[str], cwd: str | None = None, timeout: int | None = None) -> CommandResult:
        proc = subprocess.run(
            args,
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return CommandResult(returncode=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)


class DockerCommandExecutor:
    def __init__(self, container_name: str, docker_cmd: str = "docker"):
        self.container_name = str(container_name).strip()
        self.docker_cmd = docker_cmd

    def run(self, args: list[str], cwd: str | None = None, timeout: int | None = None) -> CommandResult:
        command = [self.docker_cmd, "exec"]
        if cwd:
            command.extend(["-w", str(cwd)])
        command.append(self.container_name)
        command.extend(str(item) for item in args)

        proc = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return CommandResult(returncode=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)


__all__ = ["CommandExecutor", "CommandResult", "DockerCommandExecutor", "LocalCommandExecutor"]
