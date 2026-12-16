"""Read a logical packet in bounded chunks without concatenating its payloads."""


class PacketReader:
    def __init__(self, *parts):
        self.parts = [memoryview(part).cast('B') for part in reversed(parts) if len(part)]
        self.size = sum(map(len, self.parts))

    def read(self, n):
        if n < 0:
            raise ValueError('bounded reads only')
        pieces = []
        while n and self.parts:
            part = self.parts[-1]
            pieces.append(part[:n])
            if len(part) <= n:
                self.parts.pop()
            else:
                self.parts[-1] = part[n:]
            n -= len(pieces[-1])
        return b''.join(pieces)
