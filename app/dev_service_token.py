"""Prints the DEV_SERVICE_TOKEN of one service: python -m app.dev_service_token orchestration"""

import argparse
import sys

from app.config import get_settings
from app.dev_keys import SERVICES, dev_client_id, load_or_create_key, service_token


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("service", choices=SERVICES)
    service = parser.parse_args().service
    settings = get_settings()
    if settings.auth_mode != "dev":
        sys.exit("Development tokens need AUTH_MODE=dev")
    print(service_token(settings, load_or_create_key(settings.dev_key_path), service))
    # On stderr, so that DEV_SERVICE_TOKEN=$(...) captures the token alone.
    print(f"ALLOWED_SERVICE_CLIENTS entry: {service}={dev_client_id(service)}", file=sys.stderr)


if __name__ == "__main__":
    main()
