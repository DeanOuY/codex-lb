import shlex

from harbor.agents.base import BaseAgent
from harbor.environments.base import BaseEnvironment
from harbor.models.agent.context import AgentContext

REPLICA = ["python", "/opt/replica.py"]
RECORDER = ["python3", "/opt/record.py", "--"]


class CodexLbBridgeAgent(BaseAgent):
    """Starts the proxy's replicas, one command for each line of instruction.md.

    The line `owner` starts the owner replica, which keeps running. Every
    other line is a command of the origin replica and is started through the
    recorder, which keeps its reply where the program cannot reach it.
    """

    @staticmethod
    def name() -> str:
        return "codex-lb-bridge"

    def version(self) -> str:
        return "1.0"

    async def setup(self, environment: BaseEnvironment) -> None:
        pass

    async def run(self, instruction: str, environment: BaseEnvironment, context: AgentContext) -> None:
        self.logs_dir.mkdir(parents=True, exist_ok=True)
        log = []
        for line in instruction.splitlines():
            if not line.strip():
                continue
            words = shlex.split(line)
            keeps_running = words == ["owner"]
            command = shlex.join([*REPLICA, *words] if keeps_running else [*RECORDER, *REPLICA, *words])
            result = await environment.exec(command=command, cwd="/app", user="root", timeout_sec=180)
            output = (result.stdout or "") + (result.stderr or "")
            log.append(f"$ {line}\nexit={result.return_code}\n{output}")
            (self.logs_dir / "commands.log").write_text("\n".join(log))
            # 126 and 127: the program could not be started; 125: the recorder
            # could not record. Any other status, a crash or a refusal
            # included, is a result of the code, and the checks judge it.
            if result.return_code in (126, 127) or (not keeps_running and result.return_code == 125):
                raise RuntimeError(f"could not start `{line}`: {output}")
        owner_log = await environment.exec(command="cat /tmp/owner-replica.log", user="root", timeout_sec=30)
        (self.logs_dir / "owner-replica.log").write_text((owner_log.stdout or "") + (owner_log.stderr or ""))
