"""允许以 python -m gateway 启动。"""

from gateway.server import main

if __name__ == "__main__":
    raise SystemExit(main())
