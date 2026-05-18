from __future__ import annotations

from admin_web.app import create_app


if __name__ == "__main__":
    app = create_app()
    app.run(host="127.0.0.1", port=5090, debug=False)
