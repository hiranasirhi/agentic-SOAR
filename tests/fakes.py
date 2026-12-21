"""In-memory stand-ins for the Redis calls the pipeline makes (no server)."""
import fnmatch
import time


class FakeRedis:
    def __init__(self):
        self.kv, self.lists, self.sets, self.exp = {}, {}, {}, {}

    # strings
    def get(self, k):
        return self.kv.get(k)

    def set(self, k, v, nx=False, ex=None):
        if nx and k in self.kv:
            return None
        self.kv[k] = v
        if ex:
            self.exp[k] = ex
        return True

    def setex(self, k, ttl, v):
        self.kv[k] = v
        self.exp[k] = ttl
        return True

    def incr(self, k):
        self.kv[k] = int(self.kv.get(k, 0)) + 1
        return self.kv[k]

    def expire(self, k, ttl):
        self.exp[k] = ttl
        return True

    def ttl(self, k):
        return self.exp.get(k, -1)

    def exists(self, k):
        return int(k in self.kv or k in self.lists or k in self.sets)

    def delete(self, *keys):
        n = 0
        for k in keys:
            for d in (self.kv, self.lists, self.sets):
                if k in d:
                    del d[k]
                    n += 1
        return n

    def scan_iter(self, match="*", count=None):
        return [k for k in list(self.kv) if fnmatch.fnmatch(k, match)]

    def mget(self, keys):
        return [self.kv.get(k) for k in keys]

    # lists
    def rpush(self, k, *v):
        self.lists.setdefault(k, []).extend(v)
        return len(self.lists[k])

    def lpush(self, k, *v):
        for x in v:
            self.lists.setdefault(k, []).insert(0, x)
        return len(self.lists[k])

    def lrange(self, k, a, b):
        lst = self.lists.get(k, [])
        return lst[a:] if b == -1 else lst[a:b + 1]

    def ltrim(self, k, a, b):
        self.lists[k] = self.lrange(k, a, b)
        return True

    def lrem(self, k, n, v):
        lst = self.lists.get(k, [])
        if v in lst:
            lst.remove(v)
            return 1
        return 0

    # sets
    def sadd(self, k, *v):
        s = self.sets.setdefault(k, set())
        before = len(s)
        s.update(v)
        return len(s) - before

    def srem(self, k, *v):
        s = self.sets.get(k, set())
        n = len([x for x in v if x in s])
        s.difference_update(v)
        return n

    def scard(self, k):
        return len(self.sets.get(k, set()))

    def smembers(self, k):
        return set(self.sets.get(k, set()))

    def sismember(self, k, v):
        return v in self.sets.get(k, set())

    def ping(self):
        return True


class Clock:
    def __init__(self, t=None):
        self.t = t if t is not None else time.time()

    def __call__(self):
        return self.t
