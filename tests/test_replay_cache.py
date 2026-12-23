from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock

import pytest

from httpsign.replay_cache import InMemoryReplayCache, ReplayCacheExpiredError, ReplayCacheFullError, _cache_key


class TestInMemoryReplayCache:
    @pytest.fixture(autouse=True)
    def _setup(self, monkeypatch):
        self.cache = InMemoryReplayCache()
        self.clock = Mock(return_value=100.0)
        monkeypatch.setattr("httpsign.replay_cache.time", self.clock)

    def test_claim_and_duplicate(self):
        assert self.cache.claim("key-a", "nonce", expires_at=120)
        assert not self.cache.claim("key-a", "nonce", expires_at=120)
        assert self.cache.claim("key-a", "another-nonce", expires_at=120)

    def test_nonce_is_scoped_by_key(self):
        assert self.cache.claim("key-a", "nonce", expires_at=120)
        assert self.cache.claim("key-b", "nonce", expires_at=120)

    @pytest.mark.parametrize(
        "key_id, nonce",
        (("", ""), ("a", "b"), ("é" * 1000, "x" * 10000)),
        ids=("empty", "short", "long"),
    )
    def test_cache_keys_have_fixed_size(self, key_id, nonce):
        assert self.cache.claim(key_id, nonce, expires_at=120)
        key = _cache_key(key_id, nonce)
        assert isinstance(key, bytes)
        assert len(key) == 32
        assert key in self.cache._claimed
        assert (160, key) in self.cache._expirations

    def test_cache_key_encodes_pair_unambiguously(self):
        assert _cache_key("ab", "c") != _cache_key("a", "bc")
        assert self.cache.claim("ab", "c", expires_at=120)
        assert self.cache.claim("a", "bc", expires_at=120)
        assert not self.cache.claim("ab", "c", expires_at=120)
        assert not self.cache.claim("a", "bc", expires_at=120)

    def test_expiry_is_inclusive(self):
        assert self.cache.claim("key-a", "nonce", expires_at=120)
        self.clock.return_value = 160.999
        assert not self.cache.claim("key-a", "nonce", expires_at=160)
        self.clock.return_value = 161.0
        assert self.cache.claim("key-a", "nonce", expires_at=180)

    def test_zero_retention_uses_requested_expiry(self):
        cache = InMemoryReplayCache(min_retention=0)
        assert cache.claim("key-a", "nonce", expires_at=120)
        self.clock.return_value = 120.999
        assert not cache.claim("key-a", "nonce", expires_at=120)
        self.clock.return_value = 121.0
        assert cache.claim("key-a", "nonce", expires_at=140)

    def test_can_claim_at_final_acceptance_second(self):
        self.clock.return_value = 100.75
        assert self.cache.claim("key-a", "nonce", expires_at=100)
        assert not self.cache.claim("key-a", "nonce", expires_at=100)

    def test_duplicate_does_not_shorten_or_extend_expiration(self):
        assert self.cache.claim("key-a", "nonce", expires_at=120)
        assert not self.cache.claim("key-a", "nonce", expires_at=110)
        assert not self.cache.claim("key-a", "nonce", expires_at=190)
        self.clock.return_value = 111
        assert not self.cache.claim("key-a", "nonce", expires_at=180)
        self.clock.return_value = 161
        assert self.cache.claim("key-a", "nonce", expires_at=180)

    def test_expired_entries_are_removed_on_claim(self):
        self.cache.claim("key-a", "expired", expires_at=105)
        self.cache.claim("key-a", "active", expires_at=180)
        self.clock.return_value = 161
        self.cache.claim("key-b", "new", expires_at=185)
        assert self.cache._claimed == {
            _cache_key("key-a", "active"),
            _cache_key("key-b", "new"),
        }
        assert len(self.cache._expirations) == 2

    def test_past_expiration_rejected(self):
        with pytest.raises(ReplayCacheExpiredError):
            self.cache.claim("key-a", "nonce", expires_at=99)
        assert self.cache.claim("key-a", "nonce", expires_at=120)

    def test_invalid_arguments_rejected(self, subtests):
        for expiration in (True, 120.0, None, "120"):
            with subtests.test(expiration=expiration):
                with pytest.raises(TypeError):
                    self.cache.claim("key-a", "nonce", expires_at=expiration)
        with pytest.raises(TypeError):
            self.cache.claim(None, "nonce", expires_at=120)
        with pytest.raises(TypeError):
            self.cache.claim("key-a", None, expires_at=120)
        assert self.cache.claim("key-a", "nonce", expires_at=120)

    def test_concurrent_claims_have_only_one_winner(self):
        with ThreadPoolExecutor(max_workers=16) as pool:
            results = list(
                pool.map(
                    lambda _: self.cache.claim("key-a", "nonce", expires_at=120),
                    range(128),
                )
            )
        assert sum(results) == 1

    def test_instances_do_not_share_state(self):
        assert self.cache.claim("key-a", "nonce", expires_at=120)
        assert InMemoryReplayCache().claim("key-a", "nonce", expires_at=120)

    def test_default_capacity(self):
        assert self.cache._max_entries == 100_000

    def test_invalid_capacity(self, subtests):
        for value in (True, 1.5, None, "100"):
            with subtests.test(value=value):
                with pytest.raises(TypeError, match="max_entries must be an integer"):
                    InMemoryReplayCache(max_entries=value)
        for value in (0, -1):
            with subtests.test(value=value):
                with pytest.raises(ValueError, match="max_entries must be positive"):
                    InMemoryReplayCache(max_entries=value)

    @pytest.mark.parametrize("value", (True, False, 1.5, None, "100"))
    def test_invalid_min_retention_type(self, value):
        with pytest.raises(TypeError, match="min_retention must be an integer"):
            InMemoryReplayCache(min_retention=value)

    def test_negative_min_retention(self):
        with pytest.raises(ValueError, match="min_retention must be non-negative"):
            InMemoryReplayCache(min_retention=-1)

    @pytest.mark.parametrize("expiry, expected", ((120, 228), (250, 250)))
    def test_min_retention_extends_but_never_shortens_expiry(self, expiry, expected):
        cache = InMemoryReplayCache(min_retention=128)
        assert cache.claim("key-a", "nonce", expires_at=expiry)
        self.clock.return_value = expected + 0.999
        assert not cache.claim("key-a", "nonce", expires_at=expected + 10)
        self.clock.return_value = expected + 1
        assert cache.claim("key-a", "nonce", expires_at=expected + 10)

    def test_min_retention_does_not_allow_past_expiry(self):
        cache = InMemoryReplayCache(min_retention=128)
        with pytest.raises(ReplayCacheExpiredError, match="expires_at must not be in the past"):
            cache.claim("key-a", "nonce", expires_at=99)
        assert cache.claim("key-a", "nonce", expires_at=120)

    def test_min_retention_keeps_capacity_claimed_until_expiration(self):
        cache = InMemoryReplayCache(max_entries=1, min_retention=128)
        assert cache.claim("key-a", "nonce", expires_at=120)
        self.clock.return_value = 121
        with pytest.raises(ReplayCacheFullError):
            cache.claim("key-b", "nonce", expires_at=220)
        self.clock.return_value = 229
        assert cache.claim("key-b", "nonce", expires_at=250)

    def test_capacity_is_global_and_never_evicts_active_entries(self):
        cache = InMemoryReplayCache(max_entries=2)
        assert cache.claim("key-a", "nonce", expires_at=120)
        assert cache.claim("key-b", "nonce", expires_at=120)
        with pytest.raises(ReplayCacheFullError):
            cache.claim("key-c", "nonce", expires_at=120)
        assert not cache.claim("key-a", "nonce", expires_at=120)
        assert not cache.claim("key-b", "nonce", expires_at=120)
        assert len(cache._claimed) == 2
        assert len(cache._expirations) == 2

    def test_expired_entries_free_capacity(self):
        cache = InMemoryReplayCache(max_entries=1)
        assert cache.claim("key-a", "nonce", expires_at=105)
        self.clock.return_value = 160.999
        with pytest.raises(ReplayCacheFullError):
            cache.claim("key-b", "nonce", expires_at=180)
        assert not cache.claim("key-a", "nonce", expires_at=160)
        self.clock.return_value = 161
        assert cache.claim("key-b", "nonce", expires_at=180)
        assert len(cache._claimed) == 1
        assert len(cache._expirations) == 1

    def test_concurrent_distinct_claims_cannot_exceed_capacity(self):
        cache = InMemoryReplayCache(max_entries=5)

        def claim(i):
            try:
                return cache.claim("key-a", str(i), expires_at=120)
            except ReplayCacheFullError:
                return False

        with ThreadPoolExecutor(max_workers=16) as pool:
            results = list(pool.map(claim, range(128)))
        assert sum(results) == 5
        assert len(cache._claimed) == 5
        assert len(cache._expirations) == 5
