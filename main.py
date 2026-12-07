"""Local entry point to launch the PromptShield server."""

from __future__ import annotations

import uvicorn

from promptshield.config import ShieldConfig


def main() -> None:
    cfg = ShieldConfig.from_env()
    uvicorn.run("promptshield.app:app", host=cfg.host, port=cfg.port, reload=False)


if __name__ == "__main__":
    main()
