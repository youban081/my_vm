"""Real KVM, sequential synthetic device reports. Never forward host devices."""
import hashlib
import json
import subprocess
import time
from analysis import Session, VM
from check_analysis import clean, state


def receive(run):
    until = time.monotonic() + 6
    while time.monotonic() < until and run.process.poll() is None:
        frame = run.frame()
        if frame:
            return frame
        time.sleep(.005)
    raise RuntimeError('no response frame')


def exercise(run):
    initial = receive(run)
    assert initial[43*160+36] == 255
    for x, y in [(0,0), (159,0), (159,95), (0,95), (0,95), (80,48)]:
        assert run.send(bytes((1,x,y,0)))
        assert receive(run)[160*y+x] == 255
    for key, x, y in [(6,80,48),(1,76,48),(2,80,48),(3,80,44),(4,80,48),(5,80,48)]:
        assert run.send(bytes((2,key,0,0)))
        frame = receive(run)
        assert frame[160*y+x+6] == 255
        assert (frame[160*y+x] == 255) == (key == 5)
    assert run.send(bytes((3,0,0,0)))


def main():
    if not __debug__:
        raise RuntimeError('enable assertions')
    clean()
    base = state/'linux-ext2-v1.img'
    digest = hashlib.sha256(base.read_bytes()).hexdigest()
    invalid = subprocess.run([VM,'secure-display'], stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
    assert invalid.returncode and b'local display socket required' in invalid.stderr
    clean()
    checks = []
    for case in ('edges_and_keys','invalid_coordinate','oversized','disconnect','cancel','auto_finish'):
        run = Session(live=True)
        try:
            if case == 'edges_and_keys':
                exercise(run)
            else:
                receive(run)
                if case == 'invalid_coordinate':
                    run.send(bytes((1,160,95,0)))
                elif case == 'oversized':
                    run.send(bytes((2,1,0,0,0)))
                elif case == 'disconnect':
                    run.channel.close()
                elif case == 'cancel':
                    run.stop()
            result = run.finish()
        finally:
            if run.process.poll() is None:
                run.stop()
                run.finish()
        host = result['host']
        assert host['disposal'] == 'confirmed', result
        if case in ('edges_and_keys','auto_finish'):
            assert result['status'] == 'complete', (case,run.process.returncode,run.frames,time.monotonic()-run.started,result)
            assert host['display']['frames'] == (15 if case == 'edges_and_keys' else 3)
            if case == 'auto_finish':
                assert 44000 <= host['elapsed_ms'] < 54000
        else:
            assert result['status'] == ('cancelled' if case == 'cancel' else 'incomplete')
            assert not result['guest']['events']
        assert hashlib.sha256(base.read_bytes()).hexdigest() == digest
        clean()
        checks.append(dict(case=case, status=result['status'], frames_received=run.frames,
                           elapsed_ms=round((time.monotonic()-run.started)*1000),
                           worker_peak_bytes=host.get('worker_peak_bytes'), disposed=True,
                           pending_sessions=0, remaining_scopes=0))
    print(json.dumps(dict(non_socket_rejected=True,base_sha256=digest,cases=checks),indent=2))


if __name__ == '__main__':
    main()
