"""Entry point used by PyInstaller to build the standalone ddm-client binary."""

from ddm_client.cli import main


if __name__ == "__main__":
    raise SystemExit(main())
