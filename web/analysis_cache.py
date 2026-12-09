"""Bound terminal AI response retention; durable attachments remain authoritative."""


class AnalysisCache(dict):
    """Insertion-ordered terminal cache, used under the application's AI lock.

    Pending entries cannot be evicted: existing admission bounds those to eight.
    The limit is an entry count, not a byte or process-memory guarantee. The most
    recently assigned terminal entry remains available to the submitting route.
    """

    def __init__(self, terminal_limit=32):
        if type(terminal_limit) is not int or terminal_limit < 1:
            raise ValueError('terminal_limit must be a positive integer')
        super().__init__()
        self.terminal_limit = terminal_limit

    def __setitem__(self, key, value):
        self.pop(key, None)
        super().__setitem__(key, value)
        terminal = [k for k, entry in self.items() if entry.get('status') != 'pending']
        for expired in terminal[:-self.terminal_limit]:
            del self[expired]
