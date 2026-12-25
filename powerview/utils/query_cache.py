#!/usr/bin/env python3
import datetime
import hashlib
import json
import sys
from collections import OrderedDict
from collections.abc import Mapping
from copy import deepcopy
from threading import RLock
from time import monotonic
from weakref import WeakSet

_IMMUTABLE_TYPES = frozenset((str, bytes, int, float, bool, type(None), datetime.datetime, datetime.date, datetime.timedelta))


def _fast_clone(value):
    """Fast structured clone for LDAP entry lists/dicts without deepcopy overhead."""
    t = type(value)
    if t in _IMMUTABLE_TYPES:
        return value
    if t is list:
        return [v if type(v) in _IMMUTABLE_TYPES else _fast_clone(v) for v in value]
    if t is dict:
        return {k: (v if type(v) in _IMMUTABLE_TYPES else _fast_clone(v)) for k, v in value.items()}
    if t is tuple:
        return tuple(v if type(v) in _IMMUTABLE_TYPES else _fast_clone(v) for v in value)
    if isinstance(value, Mapping):
        if hasattr(value, 'copy'):
            cloned = value.copy()
            for k, v in list(cloned.items()):
                if type(v) not in _IMMUTABLE_TYPES:
                    cloned[k] = _fast_clone(v)
            return cloned
        return {k: _fast_clone(v) for k, v in value.items()}
    if t is set:
        return set(value)
    if t is frozenset:
        return value
    return deepcopy(value)


def _estimate_size(value):
    """Approximate byte size without seen-set graph walking overhead."""
    if isinstance(value, (str, bytes)):
        return sys.getsizeof(value)
    if isinstance(value, Mapping):
        return sys.getsizeof(value) + sum(_estimate_size(k) + _estimate_size(v) for k, v in value.items())
    if isinstance(value, (list, tuple, set, frozenset)):
        return sys.getsizeof(value) + sum(_estimate_size(item) for item in value)
    return sys.getsizeof(value)


class QueryCache:
    _lock = RLock()
    _generation = 0
    _instances = WeakSet()

    def __init__(self, max_entries=256, max_bytes=64 * 1024 * 1024, cache_ttl=1800, clock=monotonic):
        self.max_entries = max_entries
        self.max_bytes = max_bytes
        self.cache_ttl = cache_ttl
        self._clock = clock
        self._entries = OrderedDict()
        self._bytes = 0
        with self._lock:
            self._instances.add(self)

    @classmethod
    def generation(cls):
        with cls._lock:
            return cls._generation

    @classmethod
    def invalidate_all(cls):
        with cls._lock:
            cls._generation += 1
            for cache in cls._instances:
                cache._entries.clear()
                cache._bytes = 0
        return True

    def _generate_cache_key(self, search_base, search_filter, search_scope, attributes, host, raw=False, cache_context=None):
        attributes = [attributes] if isinstance(attributes, str) else attributes
        query = [search_base, search_filter, search_scope, sorted(attributes) if attributes else None, host.lower(), raw, cache_context]
        return hashlib.sha256(json.dumps(query, sort_keys=True).encode()).hexdigest()

    def _result_size(self, value, seen=None):
        return _estimate_size(value)

    def _remove(self, key):
        self._bytes -= self._entries.pop(key)[2]

    def put(self, search_base, search_filter, search_scope, attributes, host, results, raw=False, cache_context=None, generation=None, meta=None):
        generation = self.generation() if generation is None else generation
        key = self._generate_cache_key(search_base, search_filter, search_scope, attributes, host, raw, cache_context)
        size = self._result_size(results) + sys.getsizeof(key)
        if self.max_entries <= 0 or size > self.max_bytes:
            with self._lock:
                if generation == self._generation and key in self._entries:
                    self._remove(key)
            return
        copied = _fast_clone(results)
        with self._lock:
            if generation != self._generation:
                return
            if key in self._entries:
                self._remove(key)
            now = self._clock()
            for expired in [k for k, entry in self._entries.items() if now - entry[0] >= self.cache_ttl]:
                self._remove(expired)
            while self._entries and (len(self._entries) >= self.max_entries or self._bytes + size > self.max_bytes):
                self._remove(next(iter(self._entries)))
            self._entries[key] = (now, copied, size, meta)
            self._bytes += size

    def set_meta(self, search_base, search_filter, search_scope, attributes, host, meta, raw=False, cache_context=None, generation=None):
        key = self._generate_cache_key(search_base, search_filter, search_scope, attributes, host, raw, cache_context)
        with self._lock:
            if generation is not None and generation != self._generation:
                return
            entry = self._entries.get(key)
            if entry is not None:
                self._entries[key] = (entry[0], entry[1], entry[2], meta)

    def get(self, search_base, search_filter, search_scope, attributes, host, raw=False, cache_context=None, generation=None):
        hit = self.lookup(search_base, search_filter, search_scope, attributes, host, raw, cache_context, generation)
        return None if hit is None else hit[1]

    def lookup(self, search_base, search_filter, search_scope, attributes, host, raw=False, cache_context=None, generation=None):
        hit = self.lookup_with_meta(search_base, search_filter, search_scope, attributes, host, raw, cache_context, generation)
        return None if hit is None else (hit[0], hit[1])

    def lookup_with_meta(self, search_base, search_filter, search_scope, attributes, host, raw=False, cache_context=None, generation=None):
        key = self._generate_cache_key(search_base, search_filter, search_scope, attributes, host, raw, cache_context)
        with self._lock:
            if generation is not None and generation != self._generation:
                return None
            entry = self._entries.get(key)
            if entry is None:
                return None
            created, results, _, meta = entry
            age = self._clock() - created
            if age >= self.cache_ttl:
                self._remove(key)
                return None
            self._entries.move_to_end(key)
        return age, _fast_clone(results), meta
