"""Read-only host checks while our fixed display fixture waits for input."""
import hashlib
import json
from pathlib import Path
import re
import stat
import subprocess

from analysis import Session, VM
from check_analysis import clean, state
from check_display import receive


def check_tasks(worker):
    """Distinguish the single userspace worker from kernel-created KVM tasks."""
    tasks = list((worker / 'task').iterdir())
    assert len(tasks) in (1, 2)
    helpers = []
    filters = set()
    for task in tasks:
        # Field 9 of stat. The parenthesized comm may contain spaces or ')'.
        flags = int((task / 'stat').read_text().rsplit(')', 1)[1].split()[6])
        kernel_worker = bool(flags & 0x00004000)  # Linux PF_USER_WORKER
        if task.name == worker.name:
            assert not kernel_worker
        else:
            name = (task / 'comm').read_text().strip()
            assert kernel_worker and name == 'kvm-nx-lpage-re', (name, kernel_worker)
            helpers.append(name)
        status = dict(line.split(':', 1) for line in (task / 'status').read_text().splitlines())
        expected = {'NoNewPrivs': 1, 'Seccomp': 2, 'Threads': len(tasks), 'TracerPid': 0}
        observed = {key: int(status[key]) for key in expected}
        assert observed == expected, observed
        filters.add(int(status['Seccomp_filters']))
        assert all(int(status['Cap' + k], 16) == 0 for k in ('Inh', 'Prm', 'Eff', 'Bnd', 'Amb'))
    count, = filters
    assert count >= 1 and len(tasks) - len(helpers) == 1
    return count, helpers


def inspect_fixture():
    session, = (state / 'sessions').iterdir()
    assert re.fullmatch('[0-9a-f]{32}', session.name)
    unit = f'vm-worker-{session.name}.scope'
    control = subprocess.check_output(
        ['/usr/bin/systemctl', '--user', 'show', '--property=ControlGroup', '--value', unit],
        text=True, timeout=3,
    ).strip()
    assert control.startswith('/') and Path(control).name == unit and '..' not in Path(control).parts
    group = Path('/sys/fs/cgroup') / control.lstrip('/')
    limits = {name: (group / name).read_text().strip()
              for name in ('memory.max', 'memory.swap.max', 'cpu.max', 'pids.max')}
    assert limits == {'memory.max': str(128 * 1024**2), 'memory.swap.max': '0',
                      'cpu.max': '100000 100000', 'pids.max': '16'}
    pids = (group / 'cgroup.procs').read_text().splitlines()
    assert pids and all(pid.isdecimal() for pid in pids)
    # Only inspect the vmctl binary in our own newly created scope.
    worker, = (Path('/proc') / pid for pid in pids if (Path('/proc') / pid / 'exe').samefile(VM))
    assert f'0::{control}' in (worker / 'cgroup').read_text().splitlines()
    count, helpers = check_tasks(worker)
    namespaces = ['user', 'mnt', 'pid', 'net', 'ipc', 'uts', 'cgroup']
    for name in namespaces:
        assert not (worker / 'ns' / name).samefile(Path('/proc/self/ns') / name)
    interfaces = [line.split(':', 1)[0].strip()
                  for line in (worker / 'net/dev').read_text().splitlines()[2:]]
    assert interfaces == ['lo']
    for table in ('route', 'tcp', 'udp', 'tcp6', 'udp6'):
        assert len((worker / 'net' / table).read_text().splitlines()) == 1
    # Never change dumpability to enable the external observer. The mandatory
    # in-worker FD allowlist runs independently before seccomp installation.
    try:
        entries = list((worker / 'fd').iterdir())
    except PermissionError:
        fd_check = dict(external_listing='permission_denied', inspected=False)
    else:
        descriptors = {int(fd.name): fd.stat() for fd in entries}
        assert stat.S_ISSOCK(descriptors[0].st_mode)
        assert all(stat.S_ISFIFO(descriptors[n].st_mode) for n in (1, 2))
        assert all(not (stat.S_ISREG(s.st_mode) or stat.S_ISDIR(s.st_mode))
                   for s in descriptors.values())
        assert sum(stat.S_ISSOCK(s.st_mode) for s in descriptors.values()) == 1
        fd_check = dict(external_listing='readable', inspected=True,
                        single_control_socket=True, no_open_regular_files_or_directories=True)
    return dict(limits=limits, isolated_namespaces=namespaces, interfaces=interfaces,
                file_descriptors=fd_check,
                no_active_tcp_udp=True, no_new_privileges=True, capabilities_zero=True,
                filter_count=count, seccomp_mode=2, userspace_threads=1,
                kernel_helpers=helpers, tracer_absent=True)


def main():
    if not __debug__:
        raise RuntimeError('assertions required')
    clean()
    with VM.open('rb') as f:
        digest = hashlib.file_digest(f, 'sha256').hexdigest()
    run = Session(live=True)
    try:
        receive(run)
        evidence = inspect_fixture()
    finally:
        run.stop()
        result = run.finish()
        clean()
    assert result['status'] == 'cancelled' and result['host']['disposal'] == 'confirmed'
    print(json.dumps(dict(vmctl_sha256=digest, **evidence, disposal_confirmed=True), indent=2))


if __name__ == '__main__':
    main()
