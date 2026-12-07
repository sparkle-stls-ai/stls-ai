"""
Configurazione della sessione di test.

Carica .env automaticamente per i run locali, coerentemente con le
altre parti dell'ecosistema STLS AI. Nessuna variabile viene sovrascritta
se già esportata a livello di shell/CI (override=False, default di
load_dotenv) — così un `export FOO=bar` esplicito prima di `pytest`
continua a vincere su quanto scritto in .env.

Se .env non esiste (es. in CI, dove le variabili arrivano dai secret
del pipeline), load_dotenv() è un no-op silenzioso: nessun errore.
"""

from pathlib import Path

import pytest
from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent.parent / ".env")


@pytest.fixture(autouse=True)
def _reset_memory_credential_cache_singletons():
    """IdentityCredentialCacheFactory/OperationalCredentialCacheFactory's
    memory backend is a process-wide singleton (issue #90) — without
    this, a credential cached by one test case would still be sitting
    there for the next one that happens to reuse the same agent_id,
    since pytest runs the whole session in one process. Reset before
    AND after each test so neither a previous nor a later test can leak
    through it."""
    from stls_identity import IdentityCredentialCacheFactory, OperationalCredentialCacheFactory

    IdentityCredentialCacheFactory.reset_memory_singleton()
    OperationalCredentialCacheFactory.reset_memory_singleton()
    yield
    IdentityCredentialCacheFactory.reset_memory_singleton()
    OperationalCredentialCacheFactory.reset_memory_singleton()