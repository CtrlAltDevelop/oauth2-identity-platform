import asyncio
import hashlib
from concurrent.futures import ThreadPoolExecutor

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

MAX_CONCURRENT_HASHES = 4  # bounds CPU and memory (4 x 64 MiB) under load
_pool = ThreadPoolExecutor(max_workers=MAX_CONCURRENT_HASHES, thread_name_prefix="argon2")

# OWASP/spec parameters (§13.3): m >= 64 MiB, t >= 3, p = 1.
_hasher = PasswordHasher(time_cost=3, memory_cost=64 * 1024, parallelism=1)
_DUMMY_HASH = _hasher.hash("dummy-secret-for-constant-time-checks")


def hash_secret(secret: str) -> str:
    return _hasher.hash(secret)


def verify_secret(secret_hash: str, secret: str) -> bool:
    try:
        return _hasher.verify(secret_hash, secret)
    except (VerificationError, InvalidHashError):
        return False


def burn_verification_time(secret: str) -> None:
    """Spend the same time as a real check so unknown clients are not distinguishable."""
    verify_secret(_DUMMY_HASH, secret)


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


async def verify_secret_async(secret_hash: str, secret: str) -> bool:
    """Argon2 is slow by design; never run it on the event loop."""
    return await asyncio.get_running_loop().run_in_executor(
        _pool, verify_secret, secret_hash, secret
    )


async def burn_verification_time_async(secret: str) -> None:
    await asyncio.get_running_loop().run_in_executor(_pool, burn_verification_time, secret)


async def hash_secret_async(secret: str) -> str:
    return await asyncio.get_running_loop().run_in_executor(_pool, hash_secret, secret)


def hash_identifier(value: str) -> str:
    """Stable, non-reversible tag for an identifier (an e-mail) that must appear in audit rows:
    lets investigators correlate attempts without storing the address (and survive erasure)."""
    return "h:" + hashlib.sha256(value.strip().lower().encode()).hexdigest()[:16]
