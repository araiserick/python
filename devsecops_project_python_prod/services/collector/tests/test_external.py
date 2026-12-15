import pytest
from src.external import ThreatIntelClient


@pytest.mark.asyncio
async def test_mock_ip_data():
    client = ThreatIntelClient()
    data = await client.get_ip_reputation("8.8.8.8")
    assert data.ip == "8.8.8.8"
    assert data.source == "mock"
    assert 3.0 <= data.cvss <= 9.8


@pytest.mark.asyncio
async def test_batch_query():
    client = ThreatIntelClient()
    results = await client.batch_query(["1.1.1.1", "2.2.2.2"])
    assert len(results) == 2
