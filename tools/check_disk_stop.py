"""Stop the fixed guest with the whole root overlay still open."""
import hashlib
import json
import os
import stat
from analysis import Session
from check_analysis import clean, state
from check_display import receive

RECORD = 112 + 4096


def observe():
    if not __debug__:
        raise RuntimeError('checks require Python assertions')
    clean()
    base = state/'linux-ext2-v1.img'
    before = hashlib.sha256(base.read_bytes()).hexdigest()
    run = Session(live=True)
    try:
        receive(run)  # The guest has completed syncfs and is waiting for input.
        path, = (state/'sessions').glob('*/overlay.cow')
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            assert stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
            assert 3*RECORD <= info.st_size <= 256*RECORD and info.st_size % RECORD == 0
            indices = set()
            for seq in range(info.st_size//RECORD):
                data = os.pread(fd, RECORD, seq*RECORD)
                assert len(data) == RECORD and data[:8] == b'VMCOW001'
                index = int.from_bytes(data[56:64],'little')
                assert index < 64 and int.from_bytes(data[64:72],'little') == seq
                assert data[24:56].hex() == before
                assert all(marker not in data for marker in (b'alphabeta',b'pristine-private',b'session-only'))
                if seq:
                    indices.add(index)
            assert len(indices) >= 3
        finally:
            os.close(fd)
    finally:
        run.stop()
        result = run.finish()
    assert result['status'] == 'cancelled' and result['host']['disposal'] == 'confirmed'
    assert not result['guest']['events'] and result['assessment']['verdict'] == 'unknown'
    clean()
    assert before == hashlib.sha256(base.read_bytes()).hexdigest()
    print(json.dumps(dict(distinct_blocks=len(indices), guest_writes=seq, plaintext_markers_absent=True,
                          cancelled_after_syncfs=True, base_unchanged=True,
                          pending_sessions=0, remaining_scopes=0, result=result),ensure_ascii=False,indent=2))


if __name__ == '__main__':
    observe()
