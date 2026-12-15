import logging

import uvicorn

from .api import app
from .config import settings

logging.basicConfig(level=logging.INFO)


def main():
    uvicorn.run(
        app,
        host=settings.service_host,
        port=settings.service_port,
    )


if __name__ == "__main__":
    main()
