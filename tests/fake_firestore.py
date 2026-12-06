"""A tiny in-memory stand-in for google.cloud.firestore.Client, enough for our stores and readers."""
import itertools

_ids = itertools.count()


class _Snap:
    def __init__(self, data, doc_id=None):
        self._data = data
        self.id = doc_id
        self.exists = data is not None

    def to_dict(self):
        return dict(self._data) if self._data is not None else None


class _Doc:
    def __init__(self, store, name):
        self.store, self.name, self.id = store, name, name

    def set(self, data, merge=False):
        if merge and self.name in self.store:
            self.store[self.name].update(data)
        else:
            self.store[self.name] = dict(data)

    def get(self):
        return _Snap(self.store.get(self.name), self.name)


class _Query:
    def __init__(self, store, field, op, value):
        self.store, self.field, self.op, self.value = store, field, op, value

    def stream(self):
        if self.op == "==":
            return [_Snap(d, k) for k, d in self.store.items() if d.get(self.field) == self.value]
        return [_Snap(d, k) for k, d in self.store.items() if d.get(self.field, 0) >= self.value]


class _Collection:
    def __init__(self, store):
        self.store = store

    def document(self, name=None):
        return _Doc(self.store, name or f"auto{next(_ids)}")

    def add(self, data):
        self.document().set(data)

    def stream(self):
        return [_Snap(d, k) for k, d in self.store.items()]

    def where(self, field=None, op=None, value=None, filter=None):
        if filter is not None:
            field, op, value = filter.field_path, filter.op_string, filter.value
        return _Query(self.store, field, op, value)


class FakeFirestore:
    def __init__(self):
        self.data: dict[str, dict] = {}

    def collection(self, name):
        return _Collection(self.data.setdefault(name, {}))
