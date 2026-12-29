"""In-memory acknowledgment and failure injection for the disk protocol tests."""


class TestVault:
    __test__ = False
    rollback = False

    def __init__(self):
        self.data = {}
        self.writes = []
        self.timeout_before = None
        self.timeout_after = None

    def get(self, label):
        return self.data.get(label)

    def put(self, label, value):
        self.writes.append(label)
        if len(self.writes) == self.timeout_before:
            raise TimeoutError(label)
        self.data[label] = value
        if len(self.writes) == self.timeout_after:
            raise TimeoutError(label)
        return True
