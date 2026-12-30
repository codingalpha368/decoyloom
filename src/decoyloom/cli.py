import argparse
import os
import secrets
import sys
from pathlib import Path

import uvicorn

from .config import Settings


def main():
    # Only use the installation that contains this module, never scripts from cwd.
    management = (
        "install",
        "configure",
        "upgrade",
        "status",
        "doctor",
        "repair",
        "guardian",
        "maintenance",
        "self-test",
        "start",
        "stop",
        "forward",
        "chatgpt-status",
        "chatgpt-logout",
        "workstation",
    )
    if len(sys.argv) > 1 and sys.argv[1] in management:
        root = Path(__file__).resolve().parents[2]
        workstation = sys.argv[1] == "workstation"
        script = root / "scripts" / ("workstation.py" if workstation else "install.py")
        if not (root / "install.sh").is_file() or not script.is_file():
            sys.exit("Run this command from a Decoyloom checkout with uv run --frozen.")
        os.chdir(root)
        os.execv(
            sys.executable,
            [sys.executable, "-I", str(script), *sys.argv[2 if workstation else 1 :]],
        )
    parser = argparse.ArgumentParser(
        description="Decoyloom sensor and evidence control plane",
        epilog="Checkout commands: " + ", ".join(management),
    )
    parser.add_argument("command", choices=["init", "sensor", "ingress", "control", "mcp"])
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int)
    parser.add_argument("--supervise", action="store_true")
    args = parser.parse_args()
    if args.supervise:
        import asyncio

        from .recovery import PORTS, run

        if args.command not in PORTS or args.port is not None:
            parser.error("Supervision requires a service on its default port")
        return asyncio.run(run(args.command, args.host))
    if args.command == "init":
        folder = Path("secrets")
        folder.mkdir(mode=0o700, exist_ok=True)
        for name in (
            "ingest_token",
            "read_token",
            "admin_token",
            "ingress_token",
            "pseudonym_salt",
        ):
            path = folder / name
            fd = (
                os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                if not path.exists()
                else None
            )
            if fd is not None:
                with os.fdopen(fd, "w") as stream:
                    stream.write(secrets.token_urlsafe(48) + "\n")
        empty_key = folder / "typesafe_api_key"
        if not empty_key.exists():
            fd = os.open(empty_key, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(fd)
        for name in ("control", "sensor"):
            Path("data", name).mkdir(parents=True, mode=0o700, exist_ok=True)
        if not Path(".env").exists():
            Path(".env").write_text(
                f"APP_UID={os.getuid()}\nAPP_GID={os.getgid()}\nSENSOR_BIND=127.0.0.1\nALLOWED_HOSTS=localhost,127.0.0.1,::1,sensor,control\nDEPLOYMENT_PROFILE=local\nJEV_ENABLED=false\nJEV_MODEL=jev-1.16.0\nJEV_PSEUDONYMIZE_IPS=true\nINGEST_TOKEN_FILE=secrets/ingest_token\nREAD_TOKEN_FILE=secrets/read_token\nADMIN_TOKEN_FILE=secrets/admin_token\nINGRESS_TOKEN_FILE=secrets/ingress_token\nPSEUDONYM_SALT_FILE=secrets/pseudonym_salt\nTYPESAFE_API_KEY_FILE=secrets/typesafe_api_key\n"
            )
            Path(".env").chmod(0o600)
        else:
            env_text = Path(".env").read_text()
            extras = []
            if "INGRESS_TOKEN_FILE=" not in env_text:
                extras.append("INGRESS_TOKEN_FILE=secrets/ingress_token")
            if "PSEUDONYM_SALT_FILE=" not in env_text:
                extras.append("PSEUDONYM_SALT_FILE=secrets/pseudonym_salt")
            if extras:
                with Path(".env").open("a") as stream:
                    stream.write("\n" + "\n".join(extras) + "\n")
        print("Created missing credentials in secrets/. No secret values printed.")
        return
    settings = Settings.from_env()
    if args.command == "mcp":
        from .management import stdio_server

        stdio_server(settings).run(transport="stdio")
        return
    if args.command == "ingress":
        from .ingress import create_ingress

        app, port = create_ingress(settings), 8080
    elif args.command == "sensor":
        from .sensor import create_sensor

        app, port = create_sensor(settings), 8080
    else:
        from .control import create_control

        app, port = create_control(settings), 8081
    uvicorn.run(
        app,
        host=args.host,
        port=args.port or port,
        proxy_headers=False,
        access_log=False,
        timeout_keep_alive=5,
        limit_concurrency=100,
        server_header=False,
    )


if __name__ == "__main__":
    main()
