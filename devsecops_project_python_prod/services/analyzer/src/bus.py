"""Redis-шина событий (очереди на Lists)."""
import json

import redis.asyncio as aioredis

from .config import settings

_client = None


def client():
    global _client
    if _client is None:
        _client = aioredis.from_url(settings.redis_url, decode_responses=True)
    return _client


async def publish(queue: str, payload: dict):
    await client().lpush(queue, json.dumps(payload))


async def consume(queue: str, timeout: int = 5):
    item = await client().brpop(queue, timeout=timeout)
    return None if item is None else json.loads(item[1])
